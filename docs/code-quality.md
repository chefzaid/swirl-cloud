# Code Quality

This repository is Bash, Python, YAML, Helm templates and Markdown. One offline
gate enforces quality: static checks, deployment policy on rendered manifests
and supply-chain pinning. [SonarQube](#sonarqube) analyzes the default branch
like an application repository's.

## How It Runs

| Where | What runs |
| --- | --- |
| Local | `./scripts/validate-repository.sh` before every commit |
| Platform CI | `validate:repository` on every branch and merge request in a digest-pinned Alpine image with an APK cache, with 8 CPUs rendering eight profiles at once ([`VALIDATION_JOBS`](testing.md#validation)) |
| Default branch | `verify:gitops`, `verify:delivery-platform`, `verify:registry-write` after Argo CD reconciles the commit; non-blocking `report:platform-artifacts` Trivy report on vendored charts and the CI image (kept 30 days); non-blocking `quality:sonar` [SonarQube analysis](#sonarqube) |

See [testing](testing.md#test-layers) for the full layer map.

## Static Checks

- `sh -n` / `bash -n` (matching each script's shebang) and ShellCheck (`shellcheck -x`, configured by [`.shellcheckrc`](../.shellcheckrc)) for every tracked shell script
- Python compilation for every tracked `.py` file and for Python embedded in ConfigMaps
- `node --check` for standalone `.js`/`.mjs` sources and JavaScript embedded in ConfigMaps, `bash -n` for embedded shell, and Lua compilation when `luajit` is present
- YAML and JSON parsing for every tracked file
- Helm lint for every render profile
- Ansible `--syntax-check` for every playbook
- relative Markdown links must point to existing files
- `git diff --check` whitespace and a scan for recognizable Cloudflare, Tailscale, GitHub, GitLab, Vault, AWS and private-key material

## Manifest And Deployment Policy

[`validate-manifests.py`](../scripts/validate-manifests.py), with its policy checks in
[`manifest_checks.py`](../scripts/lib/manifest_checks.py), enforces:

- every platform image is pinned by an `@sha256` digest
- every Deployment, StatefulSet, DaemonSet, Job and CronJob (both source manifests and rendered chart templates) declares
  `automountServiceAccountToken` and CPU/memory requests and limits for every container
- every rendered platform manifest fits under Kubernetes' 200 KiB client-side `kubectl apply` annotation budget
- every rendered workload, the subcharts' included, names a rendered PriorityClass
  ([workload priorities](operations.md#node-memory-and-eviction))
- every CronJob has a valid schedule, explicit concurrency policy and bounded history limits
- access groups, SOC forwarding configuration, Kubernetes events collector wiring and French portal translations match their contracts
- configuration exceptions and vulnerability exceptions (CVE, GHSA, vendor advisory or chart ID) name an owner, reason and bounded review/expiry date, and `scripts/release.py notices` / `vex` verify the third-party licence register and OpenVEX statements against the SBOM
- every liveness probe has a timeout of 5 seconds or more and restarts only after
  a minute of failures (`periodSeconds` × `failureThreshold` ≥ 60); every readiness
  probe has a timeout of 3 seconds or more, in the manifests and in the Traefik,
  `cloudflared` and Argo CD values. A loaded node answers slowly, and restarting a
  datastore or Keycloak disconnects every application
- no exec probe uses `$(VAR)` unless the variable has a literal `value`; probes
  expand only those, so a Secret's value would be empty
- every Ingress uses the `traefik` class and references an existing Service port
- Ingress hostnames match `DEFAULT_CLOUDFLARE_HOST_LABELS`
- Traefik entry points, alone and with the HA values layered, use only defined
  Middlewares, and `websecure` carries the HSTS and `nosniff` policy that
  `configure-cloudflare.sh` sets at the edge
- every alert names an owner and links to its section of the [alert runbooks](guides/alert-runbooks.md)
- the rendered Prometheus configuration and rules pass `promtool` and the rule unit tests in `tests/prometheus/`, and every `# swirl-cloud:file` marker resolves
- every vulnerability exception names one repository and one CVE or GHSA ID, an owner and a reason, with quoted dates and an expiry at most 92 days after its triage
- every manifest in the `platform.env` inventories exists without duplicates
- Service selectors, named ports, RBAC and chart file references resolve
- every Elasticsearch `index.lifecycle.name` names a policy that a rendered job or init container stores
- installer and GitOps renders agree for nine profiles
- retired image profiles stop rendering
- onboarding keeps branch names as strings, follows a default-branch switch and rejects unrelated revisions
- GitHub Actions are pinned by commit SHA

## SonarQube

`quality:sonar` submits the default branch to the platform SonarQube with the
platform's quality profiles: Python, JavaScript, Kubernetes manifests and Helm
templates, Dockerfiles, secrets and text. SonarQube has no Bash analyzer; ShellCheck
covers shell. [`sonar-project.properties`](../sonar-project.properties) excludes the
vendored chart archives, Dark Reader and the OCA `web_dark_mode` addon, and all
coverage: the suites run scripts and embedded programs as subprocesses and produce
no coverage report.

The file names no project key, because the repository names no installation: the
job derives it from the GitLab project path (`<group>:<project>`).
[Sonar discovery](operations.md#source-analysis) treats this repository like an
application's: it creates the project, adds the protected `SONAR_TOKEN` and starts
a scan-only pipeline (`SONAR_SCAN_ONLY=true`, only `quality:sonar` runs) when the
last analysis is over 24 hours old. The job fails, as a warning, only when the
submission fails; findings and the quality gate never fail it.

Fix a finding in the code. Mark it *Accepted* or *False positive* in SonarQube only
with a comment giving the reason, as for a ShellCheck disable.

## Conventions

- Keep shell `set -euo pipefail`, pass secrets through stdin or private files, and never in arguments or logs.
- Keep Kubernetes security contexts non-root, `RuntimeDefault` seccomp and dropped capabilities unless a documented host requirement exists.
- Keep each concern in its owning manifest or helper; see [change the owning source](development.md#change-the-owning-source).
- Use imperative, descriptive commit subjects; add `[skip ci]` only for documentation or configuration commits that must not start delivery.
- Keep generated output, journals and credentials outside Git.

## Verification And Troubleshooting

- ShellCheck failures print the rule; fix the code rather than adding a disable
  unless the rule is a documented false positive.
- `image must have an immutable digest` names the manifest; resolve the tag to its
  digest and follow [image updates](operations.md#image-updates).
- `Ingress and public DNS inventories differ` means a hostname was added in one
  place only; update both the Ingress and `platform.env`.
- `uses undefined middleware` or `HTTPS origin headers differ from the Cloudflare
  edge policy` names the Traefik values profile; align `config/traefik-values.yaml`
  with the edge ([ingress controller](dns.md#ingress-controller)).
- `a liveness probe needs a timeout` or `must fail for a minute` names the
  container: raise `timeoutSeconds` (10 for a datastore) or `failureThreshold`; give
  a slow start a `startupProbe` instead of a long `initialDelaySeconds`.
- Render failures print the profile label; reproduce it with the
  [local render](development.md#render-locally).

## Related Guides

- [Development](development.md)
- [Testing](testing.md)
- [Security](security.md)
