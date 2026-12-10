# ADR 0042: Trusted Certificates Without Cloudflare, Through cert-manager and ACME

- Status: Accepted (certificates); the rest of the edge is outlined, decided in later ADRs
- Date: 2026-12-10

## Context

A public installation needs a Cloudflare account today. With it, Cloudflare's
Origin CA issues the certificate Traefik serves, the Tunnel or the proxy carries
the traffic, and Access, the WAF and rate limiting sit in front. Without it:

- the installer writes a self-signed wildcard certificate valid for 365 days and
  never renews it (`scripts/lib/tls.sh`), so browsers warn from the first day and
  every service stops working after a year (TODO, Bugs);
- the DNS records of the platform and of each application are not created;
- the high-availability profile refuses to start (`install-control-plane.sh`).

A company that cannot or will not use a US edge provider, or that runs its own
DNS, cannot install the product (TODO §33, §63). This ADR settles the first
part, certificates, and outlines the rest.

The certificate is one Secret, `tlsSecretName`, copied into `infra`, `apps` and
`corp`; every platform Ingress names it. Traefik runs as one Deployment on a single
server and as a DaemonSet in the HA profile. The host firewall already opens ports
80 and 443 to everyone when Cloudflare is not used (`scripts/lib/node-firewall.sh`).

### Options for certificates

| | Traefik's ACME resolver | cert-manager |
| --- | --- | --- |
| Where certificates live | A file per Traefik instance (`acme.json`) | Kubernetes Secrets, in the namespaces that use them |
| Several Traefik replicas (HA) | Not shared in the open-source edition: each instance orders its own, or one must be pinned | Any number of replicas read the same Secret |
| Other consumers (probes, applications) | Cannot read the certificate | Read the Secret |
| Challenges | HTTP-01, TLS-ALPN-01, DNS-01 (lego providers) | HTTP-01, DNS-01 (built-in solvers and webhooks) |
| Monitoring | Traefik's certificate metrics | Its own metrics per Certificate, plus Traefik's |
| Project | Part of Traefik | CNCF graduated, Apache-2.0, Jetstack/Venafi maintainers |

## Decision

1. **cert-manager issues the certificates** of a public installation that does not
   use Cloudflare. Its chart is pinned in `config/platform.env` (v1.21.3, the latest
   release on 2026-12-10; its support for the pinned K3s version is checked
   against cert-manager's supported-releases table before each pin), images by
   digest, installed and upgraded like the other platform releases
   (`scripts/reconcile-platform-release.sh`), with the platform's pod security,
   resource budgets and network policies. Installations behind Cloudflare keep the
   Origin CA certificate and do not install cert-manager.
2. **One installation input chooses the source:** `TLS_SOURCE=cloudflare` (the
   default when Cloudflare is configured, as today), `acme` (the default for an
   internet-exposed installation without Cloudflare) or `self-signed` (private and
   local installations only; refused with internet exposure unless the operator
   passes it explicitly, since browsers would warn on every page).
3. **ACME with Let's Encrypt by default**, its production endpoint; the staging
   endpoint for the installation test, so test runs do not spend the production
   limits. `ACME_SERVER` and External Account Binding inputs accept another ACME
   certificate authority, an EU one for the sovereignty mode (§33). No email is
   required: Let's Encrypt no longer sends expiry mail, and the platform alerts
   itself.
4. **HTTP-01 by default, DNS-01 as an option.** HTTP-01 needs no DNS credentials
   on the platform and works with any DNS provider, so it is the default. The chart
   renders one `Certificate` per namespace (`infra`, `corp`, `apps`) whose names are
   the hosts of that namespace's platform Ingresses, with `secretName` equal to
   `tlsSecretName`, so no Ingress changes. A certificate holds at most 100 names;
   the chart fails the render above that. A wildcard needs DNS-01: offered through
   cert-manager's built-in solvers first (Cloudflare DNS without the proxy,
   Route 53, RFC 2136 for a self-run DNS server, ACME-DNS for any provider through
   one CNAME), with the provider credential in Vault; webhooks for OVHcloud,
   Scaleway, Infomaniak and Gandi are added one at a time, each reviewed, pinned and
   tested, before an installation may select it.
5. **The redirect stays.** Traefik redirects port 80 to HTTPS at the entry point.
   Let's Encrypt follows a redirect to HTTPS on port 443 and does not check the
   certificate there, so the challenge is answered by the solver's route on the
   secure entry point. The installation test confirms it; if it does not hold, the
   solver's Ingress is pinned to the `web` entry point and the redirect becomes a
   middleware that leaves `/.well-known/acme-challenge/` alone.
6. **DNS before the order.** Without a provider API the installer prints the
   `A`/`AAAA` records to create for the platform hosts and waits until each name
   resolves to the server before cert-manager orders, so a missing record does
   not spend failed orders. Applications' records are shown the same way at
   onboarding (TODO §33's application DNS, next ADR step).
7. **Expiry is watched twice.** The `certificates-valid` compliance check and the
   certificate alerts already read Traefik's served certificates; an alert on a
   `Certificate` that is not Ready for an hour, or expires within 14 days, is
   added with cert-manager's metrics, with its runbook.

Let's Encrypt's limits stay far away: three certificates (one per namespace) are
issued per renewal, every 60 days, against 50 certificates per registered domain
and 5 identical certificates a week.

### Outline of the rest of the edge (decided in later ADRs)

- Rate limiting and a web application firewall at Traefik: the CrowdSec bouncer
  plugin (its AppSec component for the WAF) next to the CrowdSec already running on
  the hosts, or Coraza; the rate limits Cloudflare applies today move there.
- The administration hosts that Cloudflare Access protects are gated by Keycloak
  through OAuth2 Proxy, which most of them already use behind Access.
- High availability without the Tunnel: a floating address (keepalived) or the
  provider's load balancer in front of the Traefik DaemonSet.
- Network-level DDoS protection is the hosting provider's (OVHcloud, Scaleway and
  Hetzner include it); the platform does not replace it.

## Consequences

- A public installation without Cloudflare gets browser-trusted certificates that
  renew themselves, which removes the self-signed bug and the first blocker of
  TODO §63's "trusted certificate and public address without Cloudflare".
- One more platform component: three small Deployments (controller, webhook,
  CA injector) and its CRDs, kept current like the others and listed in the
  licence register (Apache-2.0) and the external-services inventory (the ACME
  endpoint receives the host names).
- Port 80 must reach the server from the internet for HTTP-01; it already does
  without Cloudflare.
- Implementation order: the inputs and the self-signed refusal, cert-manager's
  release, the issuer and the per-namespace certificates, the DNS check and the
  alert, then the installation test on a domain outside Cloudflare. Done when
  that test installation serves a trusted certificate that renews (a forced
  renewal counts) and an application onboards with its own.

## Implementation (2026-12-10)

In source, tested by render and unit tests, not yet by an installation on a
domain outside Cloudflare: `TLS_SOURCE`, `TLS_ACME_SERVER` and `TLS_ACME_EMAIL`
(installer inputs and recorded identity, `tlsSource` on the root Application);
`scripts/reconcile-platform-release.sh cert-manager` (`config/cert-manager-values.yaml`);
`k8s/templates/acme-certificates.yaml`; the DNS wait (`scripts/lib/acme-dns.sh`);
the `ACMECertificateNotReady` alert. The self-signed certificate is no longer
refused on an internet-exposed server when chosen explicitly: the installer warns.
Applications' certificates and DNS-01 are not built yet.
