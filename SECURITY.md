# Security Policy

## Reporting a vulnerability

Write to **contact@swirlit.dev** with "Security" in the subject, or open a
private report with GitHub's
[private vulnerability reporting](https://github.com/chefzaid/swirl-cloud/security/advisories/new)
on this repository. Please do not open a public issue or pull request for a
vulnerability.

Include what is affected (the installer, a script, a chart template, a platform
service's configuration), the version or commit, how to reproduce it and what an
attacker gains. Reports in English or French are welcome.

## What happens next

| Step | When |
| --- | --- |
| Acknowledgement of the report | Within 3 working days |
| First assessment (confirmed or not, severity) | Within 10 working days |
| Fix released, or an advisory with a workaround | Within 90 days of the report, sooner for an actively exploited flaw |
| Public advisory | When the fix is released, agreed with the reporter |

Advisories are published as
[GitHub security advisories](https://github.com/chefzaid/swirl-cloud/security/advisories)
on this repository and listed in the release notes. Reporters are credited
unless they prefer not to be. A vulnerability that is actively exploited, or an
incident that affects the security of installations, is also reported to the
authorities as the Cyber Resilience Act requires.

## Supported versions

Releases have one channel, `stable`. A release receives security fixes until
three months after the next release; the latest release is supported until then
too. `scripts/release.py versions` lists every release's end of support, and
each release bundle carries it ([support periods](docs/guides/releases.md#support-periods)).
Installations that follow `main` through Argo CD always run the latest fixes.

## Scope

In scope: this repository's installer, scripts, Helm chart and the configuration
it applies to the platform's services. Vulnerabilities in an upstream project
(Kubernetes, Keycloak, GitLab, Vault and the others) belong to that project;
tell us too when the platform's configuration makes one exploitable.

Out of scope: denial of service by load, social engineering, and findings that
need an administrator's own credentials.
