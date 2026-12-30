---
title: Capacity, sizing and cost reporting
description: Choose a sizing profile, watch CPU, memory and storage headroom, add capacity in time, and share server costs out per environment, namespace and workload.
order: 6
updated: 2026-12-06
---

This page helps you size Swirl Cloud, see when it is getting full, decide whether to tune or add a server, and report what each environment and application costs. Read it before you onboard new applications, and review the dashboards monthly.

## How Kubernetes counts capacity

Kubernetes places pods by their **requests**: the CPU and memory a pod reserves whether it uses them or not. A cluster is full when requests reach its allocatable capacity, even if real usage is low. So plan on requests, watch usage, and keep room to lose a server. See [Kubernetes resource management](https://kubernetes.io/docs/).

| Target | Why |
| --- | --- |
| Requests below 70 % of allocatable CPU and memory | Room for rollouts, which briefly run old and new pods, and for growth |
| Requests below 100 % of the capacity left without your largest server | Pods from a failed server can restart elsewhere; required for [high availability](high-availability.md) |
| More than 30 days before any disk or volume fills | Time to clean up or expand calmly |

Each server also keeps memory away from pods: 1 GiB for the operating system and a share for Kubernetes itself (about 3.5 GiB on a 32 GiB server). A server also admits a maximum number of pods (110 by default, 200 on the `large` profile), CI jobs included.

## Sizing profiles

The platform's service sizes come from a profile, set with `SIZING_PROFILE` (setup hub: **Configure → Nodes**):

| Profile | For | What it sets |
| --- | --- | --- |
| `standard` | The minimum server (8 cores, 24 GiB, 100 GiB free) and up | Each service's own requests, limits and volume sizes |
| `large` | One server with 16+ threads and 96+ GiB of memory | Bigger GitLab, PostgreSQL, Elasticsearch (container logs kept 14 days), Prometheus (30 days of metrics), more memory for the other services, six concurrent CI jobs of up to 4 CPU and 8 GiB, and 200 pods per server |

**How to choose.** On a first installation, leave it empty: the installer suggests `large` when the server has the threads and memory for it. On reruns, empty keeps the installed profile. The platform services alone request a large share of a server (about 8 cores and 42 GiB on a reference installation with `large`, measured in December 2026), so a minimum server leaves little room for applications; the recommended server has 16 cores, 64 GiB and 500 GB of NVMe. Keep at least 30 GiB of disk free for backups and upgrades. See [requirements](../getting-started/requirements.md).

Volumes only grow: the installer refuses a profile that would shrink a volume. With more than one server, it also checks that the chosen profile still fits after losing the largest server (CPU, memory and Longhorn space) and stops if it does not. `KUBELET_MAX_PODS` overrides the pod limit, up to 252 per server; a changed limit applies at the server's next Kubernetes restart.

## Watch capacity

Grafana's **Capacity Planning** dashboard (`https://grafana.example.com/d/capacity-planning`) shows requested and used CPU and memory, requests per server, requests after losing the largest server, the cores and memory to add to stay below 70 %, the disks and volumes running out with days left, and the space left for data with one, two or three copies of each volume.

| Alert | Fires when |
| --- | --- |
| `ClusterCapacityRequestsHigh` | Requests stay above 90 % of allocatable CPU or memory for 30 minutes |
| `ClusterCannotSurviveNodeLoss` | Requests exceed the capacity left without the largest server for an hour |
| `NodeFilesystemSpaceLow`, `PersistentVolumeSpaceLow` (and `Critical`) | A disk or volume has under 20 % (10 %) free |
| `NodeFilesystemFillingWithinDay`, `PersistentVolumeFillingWithinDay` | It will fill within 24 hours |
| `NodeMaintenanceHeadroomLow` | Under 30 GiB free for backups, image pulls and upgrades |

See [alerts and incidents](alerts-and-incidents.md) for the first actions. To compare a server's pods with its limit:

```bash
kubectl get node -o custom-columns=NAME:.metadata.name,PODS:.status.allocatable.pods
```

## Add capacity

1. **Lower requests first** when requests are high but usage is low. The rightsizing table on the **Cost Showback** dashboard lists namespaces that reserve far more than they use. Lower requests in the owning manifests; each application's repository owns its own.
2. **Add a server** when usage nears the targets, or to survive a server failure. Size it from the dashboard's "cores and memory to add", then [add it](../installation/add-servers.md) with `./add-node.sh`. Moving to a larger server instead is described in [move to a new server](../migration/move-to-a-new-server.md).
3. **Grow storage** when a volume will fill within a month: clean up through the service, shorten its retention, or expand the claim (`spec.resources.requests.storage`) if the storage class allows it.

Frequent `Evicted` events (`kubectl get events -A`) mean a server needs more memory or lower requests.

## Cost showback

Cost showback divides your servers' fixed monthly price among the environments, namespaces and workloads that use them, and shows idle capacity. It is an internal allocation, not usage billing: the total never exceeds the price you record, and no billing service is involved.

### Record server costs

On each server, record its monthly rent, or its purchase price spread over its service life plus hosting and power. Record platform-wide costs (off-site backup storage, domains, licences) on one server only:

```bash
scripts/configure-node-cost.sh --monthly-cost 89.90 --currency EUR
scripts/configure-node-cost.sh --monthly-cost 89.90 --currency EUR \
  --shared backup-storage=12.50 --shared domains=3 --price-source "provider order"
scripts/configure-node-cost.sh --show
```

Each run replaces that server's figures, so repeat every `--shared` entry when you change one. `--price-date` (default today) dates the price; the Platform Report turns a price red after six months, so recheck the offer. The installer can record the first server's cost from `SERVER_MONTHLY_COST` and `COST_CURRENCY`, and the setup hub offers **Maintenance → Record this server's monthly cost**.

### How cost is allocated

1. Each server's cost is split 65 % CPU and 35 % memory, giving a price per core and per GiB on that server.
2. Every running pod is charged for the larger of its requests and its actual usage.
3. Whatever no pod requests or uses is **idle** cost.
4. Shared costs are shown separately, not spread over workloads.

Storage is part of the server price: volumes are shown by size but not charged. Currencies are shown side by side, never converted. A workload is identified by its pod's `app` label, otherwise by its name.

### Reports

Grafana's **Cost Showback** dashboard shows the monthly total split into allocated, idle and shared cost, then cost per environment, namespace and workload over time. Environments are namespaces labelled `swirl-cloud.io/application-environment`; everything else counts as shared platform. Three panels work even before you record costs: each namespace's share of CPU, storage requested per namespace, and the rightsizing table. Lowering requests moves cost to idle; your bill changes only when a server is added, resized or removed.

The dashboard also prices the same capacity at a hyperscaler's on-demand list prices (AWS, Paris region, in USD, with the price date shown), as "your whole servers" and "exactly what pods use", so you can compare renting with your fixed servers. Traffic, backups, managed services, support and discounts are left out.

For long-term trends, hourly snapshots of cost and allocation per namespace are kept 13 months. Grafana's **Platform Report** turns them into a monthly report (cost per namespace and workload, idle cost, server price age); export any table with **Inspect → Data → Download CSV**.

## Learn more

- [Console: FinOps, compliance, fleet and IaaS](../using/console-finops-compliance-and-iaas.md)
- [High availability](high-availability.md)
- [Add servers](../installation/add-servers.md)
- [Dashboards, alerts, logs and traces](../using/monitoring-and-logs.md)
- [Requirements](../getting-started/requirements.md)
- [Kubernetes](https://kubernetes.io/docs/) · [Prometheus](https://prometheus.io/docs/) · [Grafana](https://grafana.com/docs/grafana/latest/) · [Longhorn](https://longhorn.io/docs/)
