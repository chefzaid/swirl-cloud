# Security Detection

Some attacks show only in events, not metrics. Every five minutes the
`security-detection` CronJob in `infra` checks the identity events, the
Kubernetes API audit log, the hosts' SSH and sudo journal lines, Vault's and
GitLab's audit lines, Traefik's access log and the Keycloak administrators, and
posts findings to
Alertmanager with `owner: security`, `source: security-detection` and a
[runbook](alert-runbooks.md#security-detection).

## Rules

| Alert | Detects | Window |
| --- | --- | --- |
| `IdentityBruteForceThenSuccess` (critical) | Five or more failed logins for one username followed by a successful login | 15 minutes |
| `KubernetesRBACChangedOutsideGitOps` | Roles, ClusterRoles or bindings created, changed or deleted by anyone except Argo CD, K3s and Kubernetes controllers; dry-runs and rejected requests are ignored | 15 minutes |
| `KubernetesSecretReadByNewIdentity` | An identity reading Secrets that it did not read during the previous seven days; starts after seven days of audit history | 15 minutes |
| `EmergencyAccountUsed` (critical) | A sign-in with Keycloak's bootstrap administrator through any client but `admin-cli`, which only the platform's automation uses (the administration console, for example); or a request with Vault's root token from outside the Vault pod (automation uses it only through `kubectl exec` or port-forward, which arrive over loopback), labelled `user=vault-root-token`; or a GitLab web sign-in as `root` (automation uses tokens or the Rails runner), labelled `user=gitlab-root`; or a successful web POST to a local administrator sign-in endpoint at Traefik (Grafana `/login`, Portainer `/api/auth`, SonarQube `/api/authentication/login`, or Argo CD `/api/v1/session` if re-enabled — automation uses port-forward or exec rather than Traefik), labelled `user=grafana-admin`, `portainer-admin`, `sonarqube-admin`, or `argocd-admin` | 15 minutes |
| `NewPlatformAdministrator` | A user added to `platform-admins` in the platform realm, or given the `admin` role in the master realm, compared with the previous run | reported for a day |
| `HostSSHBruteForceThenSuccess` (critical) | A successful SSH login from an address that failed five or more times on the same host; Fail2ban and CrowdSec bans are not in the journal, so the failures stand in for them | 15 minutes |
| `HostSudoByNewUser` | A user running a command with sudo who is not in the learned history; the first run learns the last seven days | reported for a day |
| `WebProbingFromOneClient` | One client address forwarded by Cloudflare getting 100 or more client errors (4xx) over 30 or more paths of the public sites, from Traefik's access log; reported, not blocked | 15 minutes |
| `MalwareDetected` (critical for malware, warning for a refusal by policy) | ClamAV answered `FOUND` for a file an application sent: one finding per signature and sender, the sender named as the pod that held its address in the last hour (kube-state-metrics in Prometheus) | 15 minutes |

Each run re-posts current findings with a 30-minute end time, so an alert stays
active while its evidence is in the window, then resolves. A failed run (for
example Elasticsearch down) raises
[KubernetesJobFailed](alert-runbooks.md#kubernetesjobfailed); the
`security-monitoring` [compliance](compliance-evidence.md) control fails after
30 minutes without a successful run. The job also ends expired
[just-in-time administrator grants](../security.md#just-in-time-administration),
time-limited roles and guest accounts ([access with an end date](../security.md#access-with-an-end-date)),
and warns a week before those end.

## Data and access

The job reads `identity-audit-*` ([identity events](../security.md#identity-events)),
`kubernetes-audit-*` ([API audit log](../security.md#kubernetes-api-audit-log)),
`kubernetes-logs-host-*` (the host journal), `kubernetes-logs-v2-*` (Vault's and
GitLab's audit lines and Traefik's access log, among every container's logs) and
`malware-scans-*` (ClamAV's results,
[malware scanning](application-onboarding.md#malware-scanning)) as the
Elasticsearch user `security_detection`, and asks Prometheus which pod held a
sender's address. That user may also write `security-detection-state`
(administrator and sudo baselines), `security-findings-*` and
`access-grants`. Its password comes from an in-cluster External Secrets
generator; the Elasticsearch security bootstrap creates the account on every
sync. Keycloak is read with the bootstrap administrator, so its logins appear in
the master realm's events every five minutes.

## Change or add a rule

Rules live in [`k8s/platform/security-detection.yaml`](../../k8s/platform/security-detection.yaml).
Add a function that returns findings (`alertname`, `severity`, identifying
labels, `summary`, `description`), add it to the rule loop, write its runbook
section, give the `security_detection` role (in
[`elk.yaml`](../../k8s/platform/elk.yaml)) read on any new index (a wildcard
search silently skips an index the role cannot read, so the rule would never
fire; `tests/test-security-detection.py` checks it) and test with a harmless
event:

```bash
kubectl create rolebinding detection-test --clusterrole=view --serviceaccount=default:default -n default
kubectl delete rolebinding detection-test -n default
kubectl -n infra create job --from=cronjob/security-detection detection-test
kubectl -n infra logs job/detection-test
```

## Related Guides

- [SOC forwarding](soc-forwarding.md)
- [Alert runbooks](alert-runbooks.md)
- [Security](../security.md)
- [Compliance evidence](compliance-evidence.md)
