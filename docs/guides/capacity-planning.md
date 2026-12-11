# Capacity Planning

Kubernetes schedules pods by their **requests**, the CPU and memory a pod
reserves whether it uses them or not. A cluster is full when requests reach its
allocatable capacity, even if usage is low. Plan on requests, watch usage, and
keep room to lose a server.

## Targets

| Target | Why |
| --- | --- |
| Requests below 70 % of allocatable CPU and memory | Room for rollouts, which briefly run old and new pods, and for growth. |
| Requests below 100 % of the capacity left without the largest server | Pods from a failed host can restart elsewhere; a prerequisite for [high availability](high-availability.md). |
| More than 30 days until any filesystem or volume fills | Time to clean up or expand calmly. |

## Dashboard and alerts

Grafana's **Capacity Planning** dashboard (Applications folder) shows requested
and used CPU and memory, requests per server, requests after losing the largest
server (empty on a single server), the cores and memory to add, the storage
running out with days left at the current rate, and the space left for data
with one, two and three copies of each volume: Longhorn's schedulable disk
space after its reserve, divided by the copies (the
[storage profiles](node-enrollment.md#scheduling-and-storage); the installed
one is in `./install.sh --status`).

| Alert | Fires when |
| --- | --- |
| [`ClusterCapacityRequestsHigh`](alert-runbooks.md#clustercapacityrequestshigh) | Requests stay above 90 % of allocatable CPU or memory for 30 minutes |
| [`ClusterCannotSurviveNodeLoss`](alert-runbooks.md#clustercannotsurvivenodeloss) | Requests exceed the capacity left without the largest server for an hour |

Filesystem and volume alerts are in the [capacity runbooks](alert-runbooks.md#capacity).

| Series | Meaning |
| --- | --- |
| `swirl_cloud_capacity:requests:ratio{resource}` | Requested share of allocatable CPU or memory |
| `swirl_cloud_capacity:node_requests:ratio{node,resource}` | The same per server |
| `swirl_cloud_capacity:requests_after_node_loss:ratio{resource}` | Requests against capacity without the largest server (multi-server clusters only) |
| `swirl_cloud_capacity:additional_needed{resource}` | CPU cores or memory bytes to add so requests stay below 70 % |
| `swirl_cloud_capacity:filesystem_days_until_full`, `swirl_cloud_capacity:volume_days_until_full` | Days until full at the six-hour trend, only while shrinking |

## Deciding what to do

1. **Lower requests first** when requests are high but usage is low. The
   rightsizing table in [Cost Showback](cost-showback.md#dashboard) lists
   namespaces that reserve far more than they use. Lower requests in the owning
   manifests; application repositories own theirs.
2. **Add a server** when usage nears the targets, or to survive a host failure.
   Size it from the cores and memory to add, then follow
   [node enrollment](node-enrollment.md).
3. **Grow storage** when a volume will fill within a month: clean up through the
   service or expand the claim.

The [platform reports](platform-reports.md) keep hourly allocation per namespace
for 13 months, for long-term trends.

## Sizing profiles

Service sizes come from a profile, chosen with `SIZING_PROFILE` (setup hub:
Configure → Nodes):

| Profile | For | What it sets |
| --- | --- | --- |
| `standard` | The [minimum server](../deployment.md#support-matrix) and up | Every manifest's own requests, limits, volumes and settings. |
| `large` | One server with 16+ threads and 96+ GiB | GitLab (4 Puma workers, 20 Sidekiq threads, 16 GiB, 150 Gi data), six concurrent CI jobs of up to 4 CPU, 8 GiB and 20 GiB ephemeral storage, 8 CPU and 12 GiB for a job that [asks](../operations.md#node-memory-and-eviction) (instance and project runners, 30 Gi cache), PostgreSQL (20 Gi, `shared_buffers` 2 GB), Elasticsearch (4 GiB heap, 50 Gi, container logs kept 14 days), Prometheus (30 days or 20 GB, 30 Gi), more memory for Logstash, Kibana, Kafka, MongoDB, Keycloak, SonarQube, Grafana, Odoo (4 workers) and Argo CD, four concurrent Trivy scans, and 200 pods per node instead of 110. |

Left empty, the installer keeps the installed profile, or suggests `large` from
the host's threads and memory on a first installation. The root Application
records the profile, so Argo CD, reruns and `ansible/deploy.yml` keep it; a
changed profile is recorded there right after rendering, before any sized
manifest is applied, so Argo CD's self-heal does not restore the previous sizes. A
profile is a file in [`k8s/files/sizing/`](../../k8s/files/sizing/large.yaml):
per manifest and document it replaces exact text, then sets container
resources, environment values, arguments and volume sizes, and every entry must
still match its manifest or the render fails. Argo CD's own release adds
`config/argocd-sizing-<profile>-values.yaml`.

Volumes only grow: the installer refuses a profile that would render a volume
smaller than it is. A StatefulSet's volume templates cannot change in place, so
Kafka's volumes keep their size; expand those claims directly when needed.

### Failover budget

With more than one schedulable server, the installer also checks that the chosen
profile still fits once the largest server fails (`sizing.py check-capacity`,
right after the volume check). It counts what the scheduler counts, requests:

- the platform's Deployments and StatefulSets with the profile's requests, at their
  rendered replicas or the live pod count when HA runs more;
- every other running pod that has an owner (Helm releases, applications) at its
  live requests;
- DaemonSet pods are taken off each server's allocatable, since they run on every
  server; bare pods (CI jobs) and Jobs are transient and not counted, so keep room
  for the runner's concurrent jobs;
- Longhorn: each volume's size, or the profile's larger claim size, times its
  copies, plus claims not created yet, against the schedulable disk space of the
  storage servers other than the largest.

The installer stops when CPU, memory or Longhorn space would not fit: choose a
smaller profile, or add or enlarge servers first. When volumes keep more copies
than the servers left after a loss, it notes that they would run degraded until
the server returns. A single server has no failover budget, since losing it stops
the platform whatever the profile; it gets the [server budget](#server-budget)
instead. Run the check on its own against a rendered configuration:

```bash
python3 scripts/lib/sizing.py check-capacity --root <rendered directory> --profile large
```

### Server budget

With one schedulable server, the same check counts the same requests against
that server's allocatable CPU and memory, less its DaemonSet pods:

- above 90 % of either (the `ClusterCapacityRequestsHigh` threshold), the
  installer stops; the rest is kept for rollouts, which briefly run old and new
  pods, and for CI jobs, which are not counted;
- above the 70 % target, it notes that little is left;
- Longhorn's copies (as in the failover budget) must fit the server's schedulable
  disk space, its disks' size less their reserve.

On a fresh host, before K3s runs, only what is rendered can be counted: the
platform's Deployments and StatefulSets with the profile's requests, against the
host's cores and its memory less what
[`configure-k3s-kubelet-memory.sh`](../operations.md#node-memory-and-eviction)
will reserve (K3s's scaled share or `KUBE_RESERVED_MEMORY`, `SYSTEM_RESERVED_MEMORY`
or 1 GiB, and the 500 MiB hard eviction threshold); and the rendered claims and
StatefulSet volume templates on Longhorn, one copy each, against the size of the
filesystem under `/var/lib/longhorn` (else `/var/lib`) less Longhorn's 30 %
default-disk reserve. Not counted until K3s runs: the releases the installer adds
with Helm (Argo CD, Vault, Traefik, Longhorn, External Secrets, cert-manager,
Trivy Operator), K3s's own pods, DaemonSets and applications; on the reference
installation they request about 2.8 CPU and 4.3 GiB besides its applications, so
the fresh-host figure is a lower bound and the next rerun checks the whole. A
first installation that plans more servers is checked on a rerun once they have
joined.

`--allow-undersized-host` (the setup hub's **Install anyway**) turns a server
budget that does not fit into a warning; it never relaxes the failover budget.

Rendered on 2026-12-11, with the company applications:

| Profile | Rendered requests | Longhorn claims | Fresh-host check passes from | With the releases not rendered |
| --- | --- | --- | --- | --- |
| `standard` | 3.6 CPU, 22.3 GiB (19.7 GiB without company applications) | 166 GiB | 32 GiB of memory, a 240 GiB filesystem | about 36 GiB of memory |
| `large` | 5.3 CPU, 37.6 GiB | 455 GiB | 48 GiB of memory, a 650 GiB filesystem | about 54 GiB of memory |

A 24 GiB host offers pods about 19.4 GiB, so `standard` does not fit it; on a
32 GiB host the fresh-host check passes, but by this estimate the first rerun,
which counts the releases, would stop.

### Pods per node

A node is also full when it runs as many pods as its kubelet admits, whatever
the requests: 110 by default, and the platform alone runs about 100 on one
server, so parallel CI jobs were refused with `Too many pods`. The profile's
`node.kubeletMaxPods` sets every node's cap (`large`: 200), and the installer
input `KUBELET_MAX_PODS` overrides it. A node's /24 pod range holds 252 pods at
most. The kubelet reads the cap when K3s starts, so a changed cap reaches a
running node at its next K3s restart, or at once with
[`configure-k3s-kubelet-memory.sh --restart`](../operations.md#pods-per-node).
Compare the pods running on a node with its cap:

```bash
kubectl get node -o custom-columns=NAME:.metadata.name,PODS:.status.allocatable.pods
kubectl get pods -A --field-selector spec.nodeName=<node>,status.phase=Running --no-headers | wc -l
```

## Related Guides

- [Cost showback](cost-showback.md)
- [Platform reports](platform-reports.md)
- [Node enrollment](node-enrollment.md)
